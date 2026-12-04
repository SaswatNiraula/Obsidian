using System;
using System.Security.Cryptography;
using System.Text;

namespace Obsidian.Infrastructure.Crypto
{
    public static class AuthenticatedEncryption
    {
        public const int KeySizeBytes = 32;
        public const int IvSizeBytes = 16;
        public const int TagSizeBytes = 32;

        public static byte[] GenerateRandomBytes(int length)
        {
            if (length <= 0)
            {
                throw new ArgumentOutOfRangeException(nameof(length));
            }

            byte[] buffer = new byte[length];
            using (RandomNumberGenerator rng = RandomNumberGenerator.Create())
            {
                rng.GetBytes(buffer);
            }
            return buffer;
        }

        public static int GenerateRandomInt32()
        {
            byte[] buffer = GenerateRandomBytes(4);
            return BitConverter.ToInt32(buffer, 0);
        }

        public static void DeriveEntrySubkeys(
            byte[] rootKey,
            byte[] mvidBytes,
            int entryId,
            int entryKey,
            out byte[] encryptionKey,
            out byte[] macKey)
        {
            if (rootKey == null || rootKey.Length != KeySizeBytes)
            {
                throw new ArgumentException("Root key must be 32 bytes.", nameof(rootKey));
            }

            if (mvidBytes == null || mvidBytes.Length != 16)
            {
                throw new ArgumentException("MVID must be 16 bytes.", nameof(mvidBytes));
            }

            byte[] context = new byte[25];
            WriteInt32LittleEndian(entryId, context, 0);
            WriteInt32LittleEndian(entryKey, context, 4);
            Buffer.BlockCopy(mvidBytes, 0, context, 8, 16);

            using (HMACSHA256 kdf = new HMACSHA256(rootKey))
            {
                context[24] = 0xA1;
                encryptionKey = kdf.ComputeHash(context);

                context[24] = 0x5E;
                macKey = kdf.ComputeHash(context);
            }

            Array.Clear(context, 0, context.Length);
        }

        public static byte[] EncryptRecord(
            byte[] encryptionKey,
            byte[] macKey,
            int entryId,
            int entryKey,
            string plaintext)
        {
            if (encryptionKey == null || encryptionKey.Length != KeySizeBytes)
            {
                throw new ArgumentException("Encryption key must be 32 bytes.", nameof(encryptionKey));
            }

            if (macKey == null || macKey.Length != KeySizeBytes)
            {
                throw new ArgumentException("MAC key must be 32 bytes.", nameof(macKey));
            }

            byte[] iv = GenerateRandomBytes(IvSizeBytes);
            byte[] plainBytes = Encoding.UTF8.GetBytes(plaintext ?? string.Empty);
            byte[] cipherBytes;

            try
            {
                using (Aes aes = Aes.Create())
                {
                    if (aes == null)
                    {
                        throw new CryptographicException("Unable to instantiate AES provider.");
                    }

                    aes.KeySize = 256;
                    aes.Mode = CipherMode.CBC;
                    aes.Padding = PaddingMode.PKCS7;

                    using (ICryptoTransform encryptor = aes.CreateEncryptor(encryptionKey, iv))
                    {
                        cipherBytes = encryptor.TransformFinalBlock(plainBytes, 0, plainBytes.Length);
                    }
                }
            }
            finally
            {
                Array.Clear(plainBytes, 0, plainBytes.Length);
            }

            byte[] record = new byte[IvSizeBytes + cipherBytes.Length + TagSizeBytes];
            Buffer.BlockCopy(iv, 0, record, 0, IvSizeBytes);
            Buffer.BlockCopy(cipherBytes, 0, record, IvSizeBytes, cipherBytes.Length);

            byte[] aad = new byte[8];
            WriteInt32LittleEndian(entryId, aad, 0);
            WriteInt32LittleEndian(entryKey, aad, 4);

            using (HMACSHA256 hmac = new HMACSHA256(macKey))
            {
                hmac.TransformBlock(aad, 0, aad.Length, null, 0);
                hmac.TransformFinalBlock(record, 0, IvSizeBytes + cipherBytes.Length);
                Buffer.BlockCopy(hmac.Hash, 0, record, IvSizeBytes + cipherBytes.Length, TagSizeBytes);
            }

            Array.Clear(aad, 0, aad.Length);
            return record;
        }

        private static void WriteInt32LittleEndian(int value, byte[] buffer, int offset)
        {
            buffer[offset] = (byte)value;
            buffer[offset + 1] = (byte)(value >> 8);
            buffer[offset + 2] = (byte)(value >> 16);
            buffer[offset + 3] = (byte)(value >> 24);
        }
    }
}
