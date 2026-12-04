using System;
using System.Security.Cryptography;

namespace Obsidian.Protection.Constants
{
    internal sealed class ConstantCodec
    {
        private ConstantCodec(uint mul32, uint invMul32, int rot32, ulong mul64, ulong invMul64, int rot64)
        {
            Mul32 = mul32;
            InvMul32 = invMul32;
            Rot32 = rot32;
            Mul64 = mul64;
            InvMul64 = invMul64;
            Rot64 = rot64;
        }

        public uint Mul32 { get; }
        public uint InvMul32 { get; }
        public int Rot32 { get; }
        public ulong Mul64 { get; }
        public ulong InvMul64 { get; }
        public int Rot64 { get; }

        public static ConstantCodec Generate()
        {
            using (RandomNumberGenerator rng = RandomNumberGenerator.Create())
            {
                uint mul32 = NextUInt32(rng) | 1u;
                uint inv32 = ComputeModInverse32(mul32);
                int rot32 = 1 + (int)(NextUInt32(rng) % 31u);

                ulong mul64 = NextUInt64(rng) | 1UL;
                ulong inv64 = ComputeModInverse64(mul64);
                int rot64 = 1 + (int)(NextUInt32(rng) % 63u);

                if (unchecked(mul32 * inv32) != 1u || unchecked(mul64 * inv64) != 1UL)
                {
                    throw new InvalidOperationException("Failed to verify modular inverse.");
                }

                return new ConstantCodec(mul32, inv32, rot32, mul64, inv64, rot64);
            }
        }

        public int Encode32(int raw, int key)
        {
            uint x = unchecked((uint)raw ^ (uint)key);
            uint rotated = (x << Rot32) | (x >> (32 - Rot32));
            return unchecked((int)(rotated * Mul32));
        }

        public long Encode64(long raw, long key)
        {
            ulong x = unchecked((ulong)raw ^ (ulong)key);
            ulong rotated = (x << Rot64) | (x >> (64 - Rot64));
            return unchecked((long)(rotated * Mul64));
        }

        private static uint ComputeModInverse32(uint a)
        {
            uint inv = a;
            for (int i = 0; i < 5; i++)
            {
                inv = unchecked(inv * (2u - a * inv));
            }
            return inv;
        }

        private static ulong ComputeModInverse64(ulong a)
        {
            ulong inv = a;
            for (int i = 0; i < 6; i++)
            {
                inv = unchecked(inv * (2UL - a * inv));
            }
            return inv;
        }

        private static uint NextUInt32(RandomNumberGenerator rng)
        {
            byte[] bytes = new byte[4];
            rng.GetBytes(bytes);
            return BitConverter.ToUInt32(bytes, 0);
        }

        private static ulong NextUInt64(RandomNumberGenerator rng)
        {
            byte[] bytes = new byte[8];
            rng.GetBytes(bytes);
            return BitConverter.ToUInt64(bytes, 0);
        }
    }
}
