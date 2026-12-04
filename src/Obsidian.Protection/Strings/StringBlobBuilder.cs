using System;
using System.Collections.Generic;
using System.IO;
using Obsidian.Infrastructure.Crypto;

namespace Obsidian.Protection.Strings
{
    internal sealed class EncryptedStringPayload
    {
        public EncryptedStringPayload(byte[] blob, int[] entryKeys)
        {
            Blob = blob;
            EntryKeys = entryKeys;
        }

        public byte[] Blob { get; }
        public int[] EntryKeys { get; }
    }

    internal sealed class StringBlobBuilder
    {
        private const int BlobMagic = 0x4453424F;
        private const int BlobVersion = 1;

        public EncryptedStringPayload Build(
            IReadOnlyList<string> entries,
            DynamicKeyProgram keyProgram,
            byte[] mvidBytes)
        {
            if (entries == null || entries.Count == 0)
            {
                throw new ArgumentException("At least one string entry is required.", nameof(entries));
            }

            if (keyProgram == null)
            {
                throw new ArgumentNullException(nameof(keyProgram));
            }

            if (mvidBytes == null || mvidBytes.Length != 16)
            {
                throw new ArgumentException("MVID must be 16 bytes.", nameof(mvidBytes));
            }

            byte[] rootKey = keyProgram.ComputeRootKey(mvidBytes);
            int[] entryKeys = new int[entries.Count];

            try
            {
                byte[][] records = new byte[entries.Count][];
                int headerAndTableSize = 12 + (entries.Count + 1) * 4;
                int totalRecordBytes = 0;

                for (int i = 0; i < entries.Count; i++)
                {
                    int entryKey = AuthenticatedEncryption.GenerateRandomInt32();
                    entryKeys[i] = entryKey;

                    byte[] encKey = null;
                    byte[] macKey = null;
                    try
                    {
                        AuthenticatedEncryption.DeriveEntrySubkeys(
                            rootKey,
                            mvidBytes,
                            i,
                            entryKey,
                            out encKey,
                            out macKey);

                        records[i] = AuthenticatedEncryption.EncryptRecord(
                            encKey,
                            macKey,
                            i,
                            entryKey,
                            entries[i]);
                        totalRecordBytes += records[i].Length;
                    }
                    finally
                    {
                        if (encKey != null) Array.Clear(encKey, 0, encKey.Length);
                        if (macKey != null) Array.Clear(macKey, 0, macKey.Length);
                    }
                }

                byte[] blob = new byte[headerAndTableSize + totalRecordBytes];
                using (MemoryStream ms = new MemoryStream(blob, true))
                using (BinaryWriter writer = new BinaryWriter(ms))
                {
                    writer.Write(BlobMagic);
                    writer.Write(BlobVersion);
                    writer.Write(entries.Count);

                    int currentOffset = headerAndTableSize;
                    for (int i = 0; i < entries.Count; i++)
                    {
                        writer.Write(currentOffset);
                        currentOffset += records[i].Length;
                    }
                    writer.Write(currentOffset);

                    for (int i = 0; i < entries.Count; i++)
                    {
                        writer.Write(records[i]);
                    }
                }

                return new EncryptedStringPayload(blob, entryKeys);
            }
            finally
            {
                Array.Clear(rootKey, 0, rootKey.Length);
            }
        }
    }
}
