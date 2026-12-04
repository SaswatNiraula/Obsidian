using System;
using System.Security.Cryptography;
using System.Text;
using System.Threading;

namespace Obsidian.Runtime.Strings
{
    public static class StringDecoder
    {
        private const int BlobMagic = 0x4453424F;
        private const int BlobVersion = 1;
        private const int HeaderSize = 12;
        private const int IvSize = 16;
        private const int TagSize = 32;

        private static readonly object SyncRoot = new object();
        private static readonly byte[] BlobData;
        private static readonly byte[] MvidBytes;
        private static readonly byte[] RootKey;
        private static readonly int EntryCount;
        private static readonly bool CacheEnabled;
        private static readonly string[] Cache;
        private static readonly Aes AesProvider;

        static StringDecoder()
        {
            BlobData = LoadBlob();
            if (BlobData == null || BlobData.Length < HeaderSize + 4)
            {
                throw new CryptographicException();
            }

            if (ReadInt32(BlobData, 0) != BlobMagic || ReadInt32(BlobData, 4) != BlobVersion)
            {
                throw new CryptographicException();
            }

            EntryCount = ReadInt32(BlobData, 8);
            long tableEnd = HeaderSize + ((long)EntryCount + 1L) * 4L;
            if (EntryCount <= 0 || BlobData.Length < tableEnd)
            {
                throw new CryptographicException();
            }

            MvidBytes = typeof(StringDecoder).Module.ModuleVersionId.ToByteArray();
            uint[] state = new uint[8];
            for (int i = 0; i < 8; i++)
            {
                int offset = (i & 3) << 2;
                state[i] = (uint)(
                    MvidBytes[offset] |
                    (MvidBytes[offset + 1] << 8) |
                    (MvidBytes[offset + 2] << 16) |
                    (MvidBytes[offset + 3] << 24));
            }

            TransformState(state);

            byte[] seedBytes = new byte[32];
            try
            {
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
                    RootKey = sha.ComputeHash(seedBytes);
                }
            }
            finally
            {
                Array.Clear(state, 0, state.Length);
                Array.Clear(seedBytes, 0, seedBytes.Length);
            }

            CacheEnabled = IsCacheEnabled();
            Cache = CacheEnabled ? new string[EntryCount] : null;

            AesProvider = Aes.Create();
            if (AesProvider == null)
            {
                throw new CryptographicException();
            }
            AesProvider.KeySize = 256;
            AesProvider.Mode = CipherMode.CBC;
            AesProvider.Padding = PaddingMode.PKCS7;
        }

        public static string Get(int id, int callKey)
        {
            if ((uint)id >= (uint)EntryCount)
            {
                throw new ArgumentOutOfRangeException();
            }

            if (CacheEnabled)
            {
                string cached = Volatile.Read(ref Cache[id]);
                if (cached != null)
                {
                    return cached;
                }
            }

            lock (SyncRoot)
            {
                if (CacheEnabled)
                {
                    string cached = Cache[id];
                    if (cached != null)
                    {
                        return cached;
                    }
                }

                string decrypted = DecryptEntry(id, callKey);
                if (CacheEnabled)
                {
                    Volatile.Write(ref Cache[id], decrypted);
                }
                return decrypted;
            }
        }

        private static string DecryptEntry(int id, int callKey)
        {
            int tableOffset = HeaderSize + id * 4;
            int recordStart = ReadInt32(BlobData, tableOffset);
            int recordEnd = ReadInt32(BlobData, tableOffset + 4);
            int minRecordOffset = HeaderSize + (EntryCount + 1) * 4;

            if (recordStart < minRecordOffset ||
                recordEnd < recordStart ||
                recordEnd > BlobData.Length)
            {
                throw new CryptographicException();
            }

            int recordLength = recordEnd - recordStart;
            if (recordLength < IvSize + IvSize + TagSize)
            {
                throw new CryptographicException();
            }

            int cipherLength = recordLength - IvSize - TagSize;
            byte[] kdfContext = new byte[25];
            WriteInt32(id, kdfContext, 0);
            WriteInt32(callKey, kdfContext, 4);
            Buffer.BlockCopy(MvidBytes, 0, kdfContext, 8, 16);

            byte[] encKey = null;
            byte[] macKey = null;
            byte[] plainBytes = null;

            try
            {
                using (HMACSHA256 kdf = new HMACSHA256(RootKey))
                {
                    kdfContext[24] = 0xA1;
                    encKey = kdf.ComputeHash(kdfContext);

                    kdfContext[24] = 0x5E;
                    macKey = kdf.ComputeHash(kdfContext);
                }

                using (HMACSHA256 hmac = new HMACSHA256(macKey))
                {
                    hmac.TransformBlock(kdfContext, 0, 8, null, 0);
                    hmac.TransformFinalBlock(BlobData, recordStart, IvSize + cipherLength);
                    byte[] expectedTag = hmac.Hash;

                    int tagOffset = recordStart + IvSize + cipherLength;
                    int diff = 0;
                    for (int i = 0; i < TagSize; i++)
                    {
                        diff |= expectedTag[i] ^ BlobData[tagOffset + i];
                    }

                    if (diff != 0)
                    {
                        throw new CryptographicException();
                    }
                }

                byte[] iv = new byte[IvSize];
                Buffer.BlockCopy(BlobData, recordStart, iv, 0, IvSize);

                using (ICryptoTransform decryptor = AesProvider.CreateDecryptor(encKey, iv))
                {
                    plainBytes = decryptor.TransformFinalBlock(BlobData, recordStart + IvSize, cipherLength);
                }

                return Encoding.UTF8.GetString(plainBytes, 0, plainBytes.Length);
            }
            finally
            {
                Array.Clear(kdfContext, 0, kdfContext.Length);
                if (encKey != null) Array.Clear(encKey, 0, encKey.Length);
                if (macKey != null) Array.Clear(macKey, 0, macKey.Length);
                if (plainBytes != null) Array.Clear(plainBytes, 0, plainBytes.Length);
            }
        }

        private static int ReadInt32(byte[] data, int offset)
        {
            return data[offset] |
                   (data[offset + 1] << 8) |
                   (data[offset + 2] << 16) |
                   (data[offset + 3] << 24);
        }

        private static void WriteInt32(int value, byte[] buffer, int offset)
        {
            buffer[offset] = (byte)value;
            buffer[offset + 1] = (byte)(value >> 8);
            buffer[offset + 2] = (byte)(value >> 16);
            buffer[offset + 3] = (byte)(value >> 24);
        }

        private static void TransformState(uint[] state)
        {
        }

        private static byte[] LoadBlob()
        {
            return null;
        }

        private static bool IsCacheEnabled()
        {
            return true;
        }
    }
}
