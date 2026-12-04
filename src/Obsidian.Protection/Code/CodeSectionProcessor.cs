using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using dnlib.DotNet;
using dnlib.DotNet.Writer;
using Obsidian.Infrastructure.Crypto;
using Obsidian.Protection.Strings;

namespace Obsidian.Protection.Code
{
    internal sealed class CodeSectionProcessor
    {
        private const uint CodeSectionCharacteristics = 0x60000020u;
        private const uint DataSectionCharacteristics = 0x40000040u;
        private const int ChunkBytes = 4096;

        private readonly ModuleDefMD _module;
        private readonly IReadOnlyList<MethodDef> _encryptedMethods;
        private readonly ISet<uint> _encryptedMethodTokens;
        private readonly DynamicKeyProgram _keyProgram;
        private readonly byte[] _mvidBytes;

        private readonly string _sec1Name;
        private readonly string _sec2Name;
        private readonly string _sec3Name;

        public CodeSectionProcessor(
            ModuleDefMD module,
            IReadOnlyList<MethodDef> encryptedMethods,
            ISet<uint> encryptedMethodTokens,
            DynamicKeyProgram keyProgram,
            byte[] mvidBytes)
        {
            _module = module ?? throw new ArgumentNullException(nameof(module));
            _encryptedMethods = encryptedMethods ?? throw new ArgumentNullException(nameof(encryptedMethods));
            _encryptedMethodTokens = encryptedMethodTokens ?? throw new ArgumentNullException(nameof(encryptedMethodTokens));
            _keyProgram = keyProgram ?? throw new ArgumentNullException(nameof(keyProgram));
            _mvidBytes = mvidBytes ?? throw new ArgumentNullException(nameof(mvidBytes));

            _sec1Name = GenerateSectionName();
            _sec2Name = encryptedMethods.Count >= 2 ? GenerateSectionName(_sec1Name) : string.Empty;
            _sec3Name = GenerateSectionName(_sec1Name, _sec2Name);

            GetNameWords(_sec1Name, out uint s1w0, out uint s1w1);
            GetNameWords(_sec2Name, out uint s2w0, out uint s2w1);
            GetNameWords(_sec3Name, out uint s3w0, out uint s3w1);

            Sec1Name0 = s1w0;
            Sec1Name1 = s1w1;
            Sec2Name0 = s2w0;
            Sec2Name1 = s2w1;
            Sec3Name0 = s3w0;
            Sec3Name1 = s3w1;
        }

        public uint Sec1Name0 { get; }
        public uint Sec1Name1 { get; }
        public uint Sec2Name0 { get; }
        public uint Sec2Name1 { get; }
        public uint Sec3Name0 { get; }
        public uint Sec3Name1 { get; }

        public void OnWriterEvent(object sender, ModuleWriterEventArgs e)
        {
            if (e.Event == ModuleWriterEvent.MDEndCreateTables)
            {
                CreateSections(e.Writer);
            }
            else if (e.Event == ModuleWriterEvent.BeginStrongNameSign)
            {
                EncryptSections(e.Writer);
            }
        }

        private void CreateSections(ModuleWriterBase writer)
        {
            HashSet<MethodDef> targetSet = new HashSet<MethodDef>(_encryptedMethods);
            HashSet<dnlib.DotNet.Writer.MethodBody> unencryptedBodies = new HashSet<dnlib.DotNet.Writer.MethodBody>();

            foreach (TypeDef type in _module.GetTypes())
            {
                foreach (MethodDef method in type.Methods)
                {
                    if (!method.HasBody || targetSet.Contains(method))
                    {
                        continue;
                    }

                    dnlib.DotNet.Writer.MethodBody body = writer.Metadata.GetMethodBody(method);
                    if (body != null)
                    {
                        unencryptedBodies.Add(body);
                    }
                }
            }

            bool useSec2 = !string.IsNullOrEmpty(_sec2Name);
            PESection sec1 = new PESection(_sec1Name, CodeSectionCharacteristics);
            PESection sec2 = useSec2 ? new PESection(_sec2Name, CodeSectionCharacteristics) : null;
            PESection sec3 = new PESection(_sec3Name, DataSectionCharacteristics);

            int insertIdx = 0;
            writer.Sections.Insert(insertIdx++, sec1);
            if (sec2 != null)
            {
                writer.Sections.Insert(insertIdx++, sec2);
            }
            writer.Sections.Insert(insertIdx, sec3);

            if (writer.Constants != null)
            {
                uint? constAlign = ((ChunkList<IChunk>)writer.TextSection).Remove(writer.Constants);
                if (constAlign.HasValue)
                {
                    ((ChunkList<IChunk>)sec1).Add(writer.Constants, constAlign.Value);
                }
            }

            MethodBodyChunks chunks1 = new MethodBodyChunks(writer.TheOptions.ShareMethodBodies);
            MethodBodyChunks chunks2 = sec2 != null ? new MethodBodyChunks(writer.TheOptions.ShareMethodBodies) : null;

            ((ChunkList<IChunk>)sec1).Add(chunks1, 4u);
            if (sec2 != null)
            {
                ((ChunkList<IChunk>)sec2).Add(chunks2, 4u);
            }

            int movedCount = 0;
            for (int i = 0; i < _encryptedMethods.Count; i++)
            {
                MethodDef method = _encryptedMethods[i];
                dnlib.DotNet.Writer.MethodBody body = writer.Metadata.GetMethodBody(method);
                if (body == null || unencryptedBodies.Contains(body))
                {
                    continue;
                }

                writer.MethodBodies.Remove(body);
                if (chunks2 != null && (movedCount % 2) == 1)
                {
                    chunks2.Add(body);
                }
                else
                {
                    chunks1.Add(body);
                }

                uint rid = writer.Metadata.GetRid(method);
                if (rid != 0)
                {
                    _encryptedMethodTokens.Add(0x06000000u | rid);
                }
                movedCount++;
            }

            ((ChunkList<IChunk>)sec3).Add(new ByteArrayChunk(new byte[96]), 4u);
        }

        private void EncryptSections(ModuleWriterBase writer)
        {
            Stream stream = writer.DestinationStream;
            BinaryReader reader = new BinaryReader(stream);

            stream.Position = 60L;
            uint peOffset = reader.ReadUInt32();
            stream.Position = peOffset + 6L;
            ushort numSections = reader.ReadUInt16();
            stream.Position = peOffset + 20L;
            ushort optHeaderSize = reader.ReadUInt16();
            stream.Position = peOffset + 24L + optHeaderSize;

            uint sec1RawOffset = 0u;
            uint sec1VirtualSize = 0u;
            uint sec2RawOffset = 0u;
            uint sec2VirtualSize = 0u;
            uint sec3RawOffset = 0u;

            for (int i = 0; i < numSections; i++)
            {
                uint w0 = reader.ReadUInt32();
                uint w1 = reader.ReadUInt32();
                uint virtualSize = reader.ReadUInt32();
                reader.ReadUInt32(); // virtualAddress
                reader.ReadUInt32(); // sizeOfRawData
                uint pointerToRawData = reader.ReadUInt32();
                stream.Position += 16L;

                if (w0 == Sec1Name0 && w1 == Sec1Name1)
                {
                    sec1VirtualSize = virtualSize;
                    sec1RawOffset = pointerToRawData;
                }
                else if ((Sec2Name0 != 0u || Sec2Name1 != 0u) && w0 == Sec2Name0 && w1 == Sec2Name1)
                {
                    sec2VirtualSize = virtualSize;
                    sec2RawOffset = pointerToRawData;
                }
                else if (w0 == Sec3Name0 && w1 == Sec3Name1)
                {
                    sec3RawOffset = pointerToRawData;
                }
            }

            if (sec1RawOffset == 0u || sec1VirtualSize == 0u || sec3RawOffset == 0u)
            {
                throw new InvalidOperationException("Failed to locate encrypted PE sections.");
            }

            byte[] rootKey = _keyProgram.ComputeRootKey(_mvidBytes);
            byte[] encKey = null;
            byte[] macKey = null;

            try
            {
                byte[] kdfContext = new byte[17];
                try
                {
                    Buffer.BlockCopy(_mvidBytes, 0, kdfContext, 0, 16);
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

                byte[] metaBlock = new byte[96];
                EncryptAndAuthenticateSection(stream, 1, sec1RawOffset, sec1VirtualSize, encKey, macKey, metaBlock, 0);

                if (sec2RawOffset != 0u && sec2VirtualSize > 0u)
                {
                    EncryptAndAuthenticateSection(stream, 2, sec2RawOffset, sec2VirtualSize, encKey, macKey, metaBlock, 48);
                }

                stream.Position = sec3RawOffset;
                stream.Write(metaBlock, 0, metaBlock.Length);
            }
            finally
            {
                Array.Clear(rootKey, 0, rootKey.Length);
                if (encKey != null) Array.Clear(encKey, 0, encKey.Length);
                if (macKey != null) Array.Clear(macKey, 0, macKey.Length);
            }
        }

        private static void EncryptAndAuthenticateSection(
            Stream stream,
            int sectionId,
            uint rawOffset,
            uint virtualSize,
            byte[] encKey,
            byte[] macKey,
            byte[] metaBlock,
            int metaOffset)
        {
            byte[] sectionBytes = new byte[virtualSize];
            stream.Position = rawOffset;
            int totalRead = 0;
            while (totalRead < sectionBytes.Length)
            {
                int read = stream.Read(sectionBytes, totalRead, sectionBytes.Length - totalRead);
                if (read <= 0)
                {
                    throw new EndOfStreamException("Unexpected end of stream reading PE section.");
                }
                totalRead += read;
            }

            byte[] nonce = AuthenticatedEncryption.GenerateRandomBytes(16);
            byte[] counterBuf = new byte[ChunkBytes];
            byte[] keystreamBuf = new byte[ChunkBytes];
            byte[] zeroIv = new byte[16];

            try
            {
                using (Aes aes = Aes.Create())
                {
                    if (aes == null)
                    {
                        throw new CryptographicException("Unable to instantiate AES provider.");
                    }

                    aes.KeySize = 256;
                    aes.Mode = CipherMode.ECB;
                    aes.Padding = PaddingMode.None;

                    using (ICryptoTransform keystreamTransform = aes.CreateEncryptor(encKey, zeroIv))
                    {
                        uint blockIndex = 0u;
                        int offset = 0;

                        while (offset < sectionBytes.Length)
                        {
                            int chunk = Math.Min(ChunkBytes, sectionBytes.Length - offset);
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
                                sectionBytes[offset + j] ^= keystreamBuf[j];
                            }

                            blockIndex += (uint)blocks;
                            offset += chunk;
                        }
                    }
                }

                byte[] aadAndNonce = new byte[20];
                aadAndNonce[0] = (byte)sectionId;
                aadAndNonce[1] = (byte)(sectionId >> 8);
                aadAndNonce[2] = (byte)(sectionId >> 16);
                aadAndNonce[3] = (byte)(sectionId >> 24);
                Buffer.BlockCopy(nonce, 0, aadAndNonce, 4, 16);

                byte[] tag;
                using (HMACSHA256 hmac = new HMACSHA256(macKey))
                {
                    hmac.TransformBlock(aadAndNonce, 0, aadAndNonce.Length, null, 0);
                    hmac.TransformFinalBlock(sectionBytes, 0, sectionBytes.Length);
                    tag = hmac.Hash;
                }

                stream.Position = rawOffset;
                stream.Write(sectionBytes, 0, sectionBytes.Length);

                Buffer.BlockCopy(nonce, 0, metaBlock, metaOffset, 16);
                Buffer.BlockCopy(tag, 0, metaBlock, metaOffset + 16, 32);
            }
            finally
            {
                Array.Clear(sectionBytes, 0, sectionBytes.Length);
                Array.Clear(nonce, 0, nonce.Length);
                Array.Clear(counterBuf, 0, counterBuf.Length);
                Array.Clear(keystreamBuf, 0, keystreamBuf.Length);
            }
        }

        private static string GenerateSectionName(params string[] existing)
        {
            const string alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ";
            using (RandomNumberGenerator rng = RandomNumberGenerator.Create())
            {
                byte[] rnd = new byte[8];
                while (true)
                {
                    rng.GetBytes(rnd);
                    char[] chars = new char[8];
                    for (int i = 0; i < 8; i++)
                    {
                        chars[i] = alphabet[rnd[i] % alphabet.Length];
                    }

                    string candidate = new string(chars);
                    bool collision = false;
                    for (int i = 0; i < existing.Length; i++)
                    {
                        if (string.Equals(candidate, existing[i], StringComparison.Ordinal))
                        {
                            collision = true;
                            break;
                        }
                    }

                    if (!collision)
                    {
                        return candidate;
                    }
                }
            }
        }

        private static void GetNameWords(string name, out uint w0, out uint w1)
        {
            if (string.IsNullOrEmpty(name))
            {
                w0 = 0u;
                w1 = 0u;
                return;
            }

            byte[] bytes = Encoding.ASCII.GetBytes(name.PadRight(8, '\0'));
            w0 = BitConverter.ToUInt32(bytes, 0);
            w1 = BitConverter.ToUInt32(bytes, 4);
        }
    }
}
