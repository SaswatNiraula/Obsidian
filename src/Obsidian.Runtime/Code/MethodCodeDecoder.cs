using System;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace Obsidian.Runtime.Code
{
    public static class MethodCodeDecoder
    {
        private const uint PageReadWrite = 0x04u;
        private const int ChunkBytes = 4096;

        private static readonly object SyncRoot = new object();
        private static volatile bool _initialized;

        [DllImport("kernel32.dll", SetLastError = false)]
        private static extern bool VirtualProtect(
            IntPtr lpAddress,
            UIntPtr dwSize,
            uint flNewProtect,
            out uint lpflOldProtect);

        public static unsafe void Initialize()
        {
            if (_initialized)
            {
                return;
            }

            lock (SyncRoot)
            {
                if (_initialized)
                {
                    return;
                }

                Module module = typeof(MethodCodeDecoder).Module;
                IntPtr hInstance = Marshal.GetHINSTANCE(module);
                if (hInstance == IntPtr.Zero || hInstance == new IntPtr(-1))
                {
                    throw new InvalidOperationException();
                }

                bool flatMapped = IsFlatMappedModule(module);
                byte* basePtr = (byte*)(void*)hInstance;
                uint peOffset = *(uint*)(basePtr + 60);
                byte* ntHeader = basePtr + peOffset;
                ushort numSections = *(ushort*)(ntHeader + 6);
                ushort optHeaderSize = *(ushort*)(ntHeader + 20);
                byte* secHeader = ntHeader + 24 + optHeaderSize;

                uint s1n0 = GetSec1Name0();
                uint s1n1 = GetSec1Name1();
                uint s2n0 = GetSec2Name0();
                uint s2n1 = GetSec2Name1();
                uint s3n0 = GetSec3Name0();
                uint s3n1 = GetSec3Name1();

                byte* sec1Ptr = null;
                uint sec1Len = 0u;
                byte* sec2Ptr = null;
                uint sec2Len = 0u;
                byte* sec3Ptr = null;
                uint sec3Len = 0u;

                for (int i = 0; i < numSections; i++)
                {
                    uint w0 = *(uint*)(secHeader + 0);
                    uint w1 = *(uint*)(secHeader + 4);
                    uint virtualSize = *(uint*)(secHeader + 8);
                    uint virtualAddress = *(uint*)(secHeader + 12);
                    uint pointerToRawData = *(uint*)(secHeader + 20);

                    byte* dataPtr = basePtr + (flatMapped ? pointerToRawData : virtualAddress);

                    if (w0 == s1n0 && w1 == s1n1)
                    {
                        sec1Ptr = dataPtr;
                        sec1Len = virtualSize;
                    }
                    else if ((s2n0 != 0u || s2n1 != 0u) && w0 == s2n0 && w1 == s2n1)
                    {
                        sec2Ptr = dataPtr;
                        sec2Len = virtualSize;
                    }
                    else if (w0 == s3n0 && w1 == s3n1)
                    {
                        sec3Ptr = dataPtr;
                        sec3Len = virtualSize;
                    }

                    secHeader += 40;
                }

                if (sec1Ptr == null || sec1Len == 0u || sec3Ptr == null || sec3Len < 96u)
                {
                    throw new CryptographicException();
                }

                byte[] mvidBytes = module.ModuleVersionId.ToByteArray();
                uint[] state = new uint[8];
                byte[] seedBytes = new byte[32];
                byte[] rootKey = null;
                byte[] encKey = null;
                byte[] macKey = null;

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
                            kdfContext[16] = 0xC3;
                            encKey = kdf.ComputeHash(kdfContext);

                            kdfContext[16] = 0x3C;
                            macKey = kdf.ComputeHash(kdfContext);
                        }
                    }
                    finally
                    {
                        Array.Clear(kdfContext, 0, kdfContext.Length);
                    }

                    VerifyAndDecryptSection(1, sec1Ptr, sec1Len, sec3Ptr, encKey, macKey);
                    if (sec2Ptr != null && sec2Len > 0u)
                    {
                        VerifyAndDecryptSection(2, sec2Ptr, sec2Len, sec3Ptr + 48, encKey, macKey);
                    }

                    _initialized = true;
                }
                finally
                {
                    Array.Clear(mvidBytes, 0, mvidBytes.Length);
                    Array.Clear(state, 0, state.Length);
                    Array.Clear(seedBytes, 0, seedBytes.Length);
                    if (rootKey != null) Array.Clear(rootKey, 0, rootKey.Length);
                    if (encKey != null) Array.Clear(encKey, 0, encKey.Length);
                    if (macKey != null) Array.Clear(macKey, 0, macKey.Length);
                }
            }
        }

        private static unsafe void VerifyAndDecryptSection(
            int sectionId,
            byte* secPtr,
            uint secLen,
            byte* metaPtr,
            byte[] encKey,
            byte[] macKey)
        {
            byte[] nonce = new byte[16];
            byte[] aadAndNonce = new byte[20];
            byte[] buffer = new byte[ChunkBytes];
            byte[] counterBuf = new byte[ChunkBytes];
            byte[] keystreamBuf = new byte[ChunkBytes];
            byte[] zeroIv = new byte[16];

            try
            {
                aadAndNonce[0] = (byte)sectionId;
                aadAndNonce[1] = (byte)(sectionId >> 8);
                aadAndNonce[2] = (byte)(sectionId >> 16);
                aadAndNonce[3] = (byte)(sectionId >> 24);

                for (int i = 0; i < 16; i++)
                {
                    byte b = metaPtr[i];
                    nonce[i] = b;
                    aadAndNonce[4 + i] = b;
                }

                using (HMACSHA256 hmac = new HMACSHA256(macKey))
                {
                    hmac.TransformBlock(aadAndNonce, 0, aadAndNonce.Length, null, 0);

                    uint offset = 0u;
                    while (offset < secLen)
                    {
                        int chunk = (int)Math.Min(ChunkBytes, secLen - offset);
                        Marshal.Copy((IntPtr)(secPtr + offset), buffer, 0, chunk);
                        hmac.TransformBlock(buffer, 0, chunk, null, 0);
                        offset += (uint)chunk;
                    }

                    hmac.TransformFinalBlock(Array.Empty<byte>(), 0, 0);
                    byte[] expectedTag = hmac.Hash;

                    int diff = 0;
                    for (int i = 0; i < 32; i++)
                    {
                        diff |= expectedTag[i] ^ metaPtr[16 + i];
                    }

                    if (diff != 0)
                    {
                        throw new CryptographicException();
                    }
                }

                if (!VirtualProtect((IntPtr)secPtr, new UIntPtr(secLen), PageReadWrite, out uint oldProtect))
                {
                    throw new CryptographicException();
                }

                try
                {
                    using (Aes aes = Aes.Create())
                    {
                        if (aes == null)
                        {
                            throw new CryptographicException();
                        }

                        aes.KeySize = 256;
                        aes.Mode = CipherMode.ECB;
                        aes.Padding = PaddingMode.None;

                        using (ICryptoTransform keystreamTransform = aes.CreateEncryptor(encKey, zeroIv))
                        {
                            uint blockIndex = 0u;
                            uint offset = 0u;

                            while (offset < secLen)
                            {
                                int chunk = (int)Math.Min(ChunkBytes, secLen - offset);
                                int blocks = (chunk + 15) >> 4;
                                int paddedBytes = blocks << 4;

                                for (int b = 0; b < blocks; b++)
                                {
                                    int baseIdx = b << 4;
                                    Buffer.BlockCopy(nonce, 0, counterBuf, baseIdx, 12);
                                    uint ctr = blockIndex + (uint)b;
                                    counterBuf[baseIdx + 12] = (byte)ctr;
                                    counterBuf[baseIdx + 13] = (byte)(ctr >> 8);
                                    counterBuf[baseIdx + 14] = (byte)(ctr >> 16);
                                    counterBuf[baseIdx + 15] = (byte)(ctr >> 24);
                                }

                                keystreamTransform.TransformBlock(counterBuf, 0, paddedBytes, keystreamBuf, 0);

                                for (int j = 0; j < chunk; j++)
                                {
                                    secPtr[offset + j] ^= keystreamBuf[j];
                                }

                                blockIndex += (uint)blocks;
                                offset += (uint)chunk;
                            }
                        }
                    }
                }
                finally
                {
                    VirtualProtect((IntPtr)secPtr, new UIntPtr(secLen), oldProtect, out uint _);
                }
            }
            finally
            {
                Array.Clear(nonce, 0, nonce.Length);
                Array.Clear(aadAndNonce, 0, aadAndNonce.Length);
                Array.Clear(buffer, 0, buffer.Length);
                Array.Clear(counterBuf, 0, counterBuf.Length);
                Array.Clear(keystreamBuf, 0, keystreamBuf.Length);
            }
        }

        private static bool IsFlatMappedModule(Module module)
        {
            string name = module.Name;
            return name.Length > 0 && name[0] == '<';
        }

        private static void TransformState(uint[] state)
        {
        }

        private static uint GetSec1Name0() { return 0u; }
        private static uint GetSec1Name1() { return 0u; }
        private static uint GetSec2Name0() { return 0u; }
        private static uint GetSec2Name1() { return 0u; }
        private static uint GetSec3Name0() { return 0u; }
        private static uint GetSec3Name1() { return 0u; }
    }
}
