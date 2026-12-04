using System;
using System.IO;
using System.Security.Cryptography;
using Obsidian.Infrastructure.Crypto;
using Obsidian.Protection.Strings;

namespace Obsidian.Protection.Constants
{
    internal sealed class EncryptedConstantPayload
    {
        public EncryptedConstantPayload(
            byte[] blob,
            int[] i4Keys,
            long[] i8Keys,
            int[] r4Keys,
            long[] r8Keys)
        {
            Blob = blob;
            I4Keys = i4Keys;
            I8Keys = i8Keys;
            R4Keys = r4Keys;
            R8Keys = r8Keys;
        }

        public byte[] Blob { get; }
        public int[] I4Keys { get; }
        public long[] I8Keys { get; }
        public int[] R4Keys { get; }
        public long[] R8Keys { get; }
    }

    internal sealed class ConstantBlobBuilder
    {
        private const int BlobMagic = 0x434E544F;
        private const int BlobVersion = 1;

        public EncryptedConstantPayload Build(
            ConstantAnalysisResult analysis,
            ConstantCodec codec,
            DynamicKeyProgram keyProgram,
            byte[] mvidBytes)
        {
            if (analysis == null) throw new ArgumentNullException(nameof(analysis));
            if (codec == null) throw new ArgumentNullException(nameof(codec));
            if (keyProgram == null) throw new ArgumentNullException(nameof(keyProgram));
            if (mvidBytes == null || mvidBytes.Length != 16)
            {
                throw new ArgumentException("MVID must be 16 bytes.", nameof(mvidBytes));
            }

            int[] i4Keys = new int[analysis.I4Entries.Count];
            long[] i8Keys = new long[analysis.I8Entries.Count];
            int[] r4Keys = new int[analysis.R4BitEntries.Count];
            long[] r8Keys = new long[analysis.R8BitEntries.Count];

            int plainSize = 16 +
                            analysis.I4Entries.Count * 4 +
                            analysis.I8Entries.Count * 8 +
                            analysis.R4BitEntries.Count * 4 +
                            analysis.R8BitEntries.Count * 8;

            byte[] plainBytes = new byte[plainSize];
            byte[] rootKey = keyProgram.ComputeRootKey(mvidBytes);
            byte[] encKey = null;
            byte[] macKey = null;

            try
            {
                using (RandomNumberGenerator rng = RandomNumberGenerator.Create())
                using (MemoryStream ms = new MemoryStream(plainBytes, true))
                using (BinaryWriter writer = new BinaryWriter(ms))
                {
                    writer.Write(analysis.I4Entries.Count);
                    writer.Write(analysis.I8Entries.Count);
                    writer.Write(analysis.R4BitEntries.Count);
                    writer.Write(analysis.R8BitEntries.Count);

                    for (int i = 0; i < analysis.I4Entries.Count; i++)
                    {
                        int key = NextInt32(rng);
                        i4Keys[i] = key;
                        writer.Write(codec.Encode32(analysis.I4Entries[i], key));
                    }

                    for (int i = 0; i < analysis.I8Entries.Count; i++)
                    {
                        long key = NextInt64(rng);
                        i8Keys[i] = key;
                        writer.Write(codec.Encode64(analysis.I8Entries[i], key));
                    }

                    for (int i = 0; i < analysis.R4BitEntries.Count; i++)
                    {
                        int key = NextInt32(rng);
                        r4Keys[i] = key;
                        writer.Write(codec.Encode32(analysis.R4BitEntries[i], key));
                    }

                    for (int i = 0; i < analysis.R8BitEntries.Count; i++)
                    {
                        long key = NextInt64(rng);
                        r8Keys[i] = key;
                        writer.Write(codec.Encode64(analysis.R8BitEntries[i], key));
                    }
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

                byte[] iv = AuthenticatedEncryption.GenerateRandomBytes(AuthenticatedEncryption.IvSizeBytes);
                byte[] cipherBytes;
                using (Aes aes = Aes.Create())
                {
                    if (aes == null)
                    {
                        throw new CryptographicException("Unable to instantiate AES provider.");
                    }

                    aes.KeySize = 256;
                    aes.Mode = CipherMode.CBC;
                    aes.Padding = PaddingMode.PKCS7;

                    using (ICryptoTransform encryptor = aes.CreateEncryptor(encKey, iv))
                    {
                        cipherBytes = encryptor.TransformFinalBlock(plainBytes, 0, plainBytes.Length);
                    }
                }

                int authenticatedLength = 8 + AuthenticatedEncryption.IvSizeBytes + cipherBytes.Length;
                byte[] blob = new byte[authenticatedLength + AuthenticatedEncryption.TagSizeBytes];

                WriteInt32(BlobMagic, blob, 0);
                WriteInt32(BlobVersion, blob, 4);
                Buffer.BlockCopy(iv, 0, blob, 8, AuthenticatedEncryption.IvSizeBytes);
                Buffer.BlockCopy(cipherBytes, 0, blob, 8 + AuthenticatedEncryption.IvSizeBytes, cipherBytes.Length);

                using (HMACSHA256 hmac = new HMACSHA256(macKey))
                {
                    byte[] tag = hmac.ComputeHash(blob, 0, authenticatedLength);
                    Buffer.BlockCopy(tag, 0, blob, authenticatedLength, AuthenticatedEncryption.TagSizeBytes);
                }

                return new EncryptedConstantPayload(blob, i4Keys, i8Keys, r4Keys, r8Keys);
            }
            finally
            {
                Array.Clear(plainBytes, 0, plainBytes.Length);
                Array.Clear(rootKey, 0, rootKey.Length);
                if (encKey != null) Array.Clear(encKey, 0, encKey.Length);
                if (macKey != null) Array.Clear(macKey, 0, macKey.Length);
            }
        }

        private static int NextInt32(RandomNumberGenerator rng)
        {
            byte[] bytes = new byte[4];
            rng.GetBytes(bytes);
            return BitConverter.ToInt32(bytes, 0);
        }

        private static long NextInt64(RandomNumberGenerator rng)
        {
            byte[] bytes = new byte[8];
            rng.GetBytes(bytes);
            return BitConverter.ToInt64(bytes, 0);
        }

        private static void WriteInt32(int value, byte[] buffer, int offset)
        {
            buffer[offset] = (byte)value;
            buffer[offset + 1] = (byte)(value >> 8);
            buffer[offset + 2] = (byte)(value >> 16);
            buffer[offset + 3] = (byte)(value >> 24);
        }
    }
}
