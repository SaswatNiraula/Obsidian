using System;
using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace Obsidian.Runtime.Constants
{
    public static class ConstantDecoder
    {
        [StructLayout(LayoutKind.Explicit)]
        private struct FloatBitsUnion
        {
            [FieldOffset(0)]
            public float FloatValue;

            [FieldOffset(0)]
            public int IntValue;
        }

        private const int BlobMagic = 0x434E544F;
        private const int BlobVersion = 1;
        private const int HeaderSize = 8;
        private const int IvSize = 16;
        private const int TagSize = 32;

        private static readonly int[] I4Values;
        private static readonly long[] I8Values;
        private static readonly int[] R4Bits;
        private static readonly long[] R8Bits;
        private static readonly uint InvMul32;
        private static readonly int Rot32;
        private static readonly ulong InvMul64;
        private static readonly int Rot64;

        static ConstantDecoder()
        {
            byte[] blob = LoadBlob();
            if (blob == null || blob.Length < HeaderSize + IvSize + IvSize + TagSize)
            {
                throw new CryptographicException();
            }

            if (ReadInt32(blob, 0) != BlobMagic || ReadInt32(blob, 4) != BlobVersion)
            {
                throw new CryptographicException();
            }

            byte[] mvidBytes = typeof(ConstantDecoder).Module.ModuleVersionId.ToByteArray();
            uint[] state = new uint[8];
            byte[] seedBytes = new byte[32];
            byte[] rootKey = null;
            byte[] encKey = null;
            byte[] macKey = null;
            byte[] plainBytes = null;

            try
            {
                for (int i = 0; i < 8; i++)
                {
                    int offset = (i & 3) << 2;
                    state[i] = (uint)(
                        mvidBytes[offset] |
                        (mvidBytes[offset + 1] << 8) |
                        (mvidBytes[offset + 2] << 16) |
                        (mvidBytes[offset + 3] << 24));
                }

                TransformState(state);

                for (int i = 0; i < 8; i++)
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
                    rootKey = sha.ComputeHash(seedBytes);
                }

                byte[] kdfContext = new byte[17];
                try
                {
                    Buffer.BlockCopy(mvidBytes, 0, kdfContext, 0, 16);
                    using (HMACSHA256 kdf = new HMACSHA256(rootKey))
                    {
                        kdfContext[16] = 0xB2;
                        encKey = kdf.ComputeHash(kdfContext);

                        kdfContext[16] = 0x4D;
                        macKey = kdf.ComputeHash(kdfContext);
                    }
                }
                finally
                {
                    Array.Clear(kdfContext, 0, kdfContext.Length);
                }

                int authenticatedLength = blob.Length - TagSize;
                using (HMACSHA256 hmac = new HMACSHA256(macKey))
                {
                    byte[] expectedTag = hmac.ComputeHash(blob, 0, authenticatedLength);
                    int diff = 0;
                    for (int i = 0; i < TagSize; i++)
                    {
                        diff |= expectedTag[i] ^ blob[authenticatedLength + i];
                    }

                    if (diff != 0)
                    {
                        throw new CryptographicException();
                    }
                }

                byte[] iv = new byte[IvSize];
                Buffer.BlockCopy(blob, HeaderSize, iv, 0, IvSize);
                int cipherOffset = HeaderSize + IvSize;
                int cipherLength = authenticatedLength - cipherOffset;

                using (Aes aes = Aes.Create())
                {
                    if (aes == null)
                    {
                        throw new CryptographicException();
                    }

                    aes.KeySize = 256;
                    aes.Mode = CipherMode.CBC;
                    aes.Padding = PaddingMode.PKCS7;

                    using (ICryptoTransform decryptor = aes.CreateDecryptor(encKey, iv))
                    {
                        plainBytes = decryptor.TransformFinalBlock(blob, cipherOffset, cipherLength);
                    }
                }

                if (plainBytes.Length < 16)
                {
                    throw new CryptographicException();
                }

                int countI4 = ReadInt32(plainBytes, 0);
                int countI8 = ReadInt32(plainBytes, 4);
                int countR4 = ReadInt32(plainBytes, 8);
                int countR8 = ReadInt32(plainBytes, 12);

                if (countI4 < 0 || countI8 < 0 || countR4 < 0 || countR8 < 0)
                {
                    throw new CryptographicException();
                }

                long expectedBytes = 16L + countI4 * 4L + countI8 * 8L + countR4 * 4L + countR8 * 8L;
                if (expectedBytes != plainBytes.Length)
                {
                    throw new CryptographicException();
                }

                I4Values = countI4 > 0 ? new int[countI4] : Array.Empty<int>();
                I8Values = countI8 > 0 ? new long[countI8] : Array.Empty<long>();
                R4Bits = countR4 > 0 ? new int[countR4] : Array.Empty<int>();
                R8Bits = countR8 > 0 ? new long[countR8] : Array.Empty<long>();

                int cursor = 16;
                for (int i = 0; i < countI4; i++)
                {
                    I4Values[i] = ReadInt32(plainBytes, cursor);
                    cursor += 4;
                }
                for (int i = 0; i < countI8; i++)
                {
                    I8Values[i] = ReadInt64(plainBytes, cursor);
                    cursor += 8;
                }
                for (int i = 0; i < countR4; i++)
                {
                    R4Bits[i] = ReadInt32(plainBytes, cursor);
                    cursor += 4;
                }
                for (int i = 0; i < countR8; i++)
                {
                    R8Bits[i] = ReadInt64(plainBytes, cursor);
                    cursor += 8;
                }
            }
            finally
            {
                Array.Clear(mvidBytes, 0, mvidBytes.Length);
                Array.Clear(state, 0, state.Length);
                Array.Clear(seedBytes, 0, seedBytes.Length);
                if (rootKey != null) Array.Clear(rootKey, 0, rootKey.Length);
                if (encKey != null) Array.Clear(encKey, 0, encKey.Length);
                if (macKey != null) Array.Clear(macKey, 0, macKey.Length);
                if (plainBytes != null) Array.Clear(plainBytes, 0, plainBytes.Length);
            }

            InvMul32 = GetInvMul32();
            Rot32 = GetRot32();
            InvMul64 = GetInvMul64();
            Rot64 = GetRot64();
        }

        public static int GetI4(int id, int key)
        {
            if ((uint)id >= (uint)I4Values.Length)
            {
                throw new ArgumentOutOfRangeException();
            }

            uint v = unchecked((uint)I4Values[id] * InvMul32);
            v = (v >> Rot32) | (v << (32 - Rot32));
            return unchecked((int)(v ^ (uint)key));
        }

        public static long GetI8(int id, long key)
        {
            if ((uint)id >= (uint)I8Values.Length)
            {
                throw new ArgumentOutOfRangeException();
            }

            ulong v = unchecked((ulong)I8Values[id] * InvMul64);
            v = (v >> Rot64) | (v << (64 - Rot64));
            return unchecked((long)(v ^ (ulong)key));
        }

        public static float GetR4(int id, int key)
        {
            if ((uint)id >= (uint)R4Bits.Length)
            {
                throw new ArgumentOutOfRangeException();
            }

            uint v = unchecked((uint)R4Bits[id] * InvMul32);
            v = (v >> Rot32) | (v << (32 - Rot32));
            FloatBitsUnion union = default(FloatBitsUnion);
            union.IntValue = unchecked((int)(v ^ (uint)key));
            return union.FloatValue;
        }

        public static double GetR8(int id, long key)
        {
            if ((uint)id >= (uint)R8Bits.Length)
            {
                throw new ArgumentOutOfRangeException();
            }

            ulong v = unchecked((ulong)R8Bits[id] * InvMul64);
            v = (v >> Rot64) | (v << (64 - Rot64));
            return BitConverter.Int64BitsToDouble(unchecked((long)(v ^ (ulong)key)));
        }

        private static int ReadInt32(byte[] data, int offset)
        {
            return data[offset] |
                   (data[offset + 1] << 8) |
                   (data[offset + 2] << 16) |
                   (data[offset + 3] << 24);
        }

        private static long ReadInt64(byte[] data, int offset)
        {
            uint lo = (uint)ReadInt32(data, offset);
            uint hi = (uint)ReadInt32(data, offset + 4);
            return unchecked((long)(((ulong)hi << 32) | lo));
        }

        private static void TransformState(uint[] state)
        {
        }

        private static byte[] LoadBlob()
        {
            return null;
        }

        private static uint GetInvMul32()
        {
            return 1u;
        }

        private static int GetRot32()
        {
            return 1;
        }

        private static ulong GetInvMul64()
        {
            return 1UL;
        }

        private static int GetRot64()
        {
            return 1;
        }
    }
}
