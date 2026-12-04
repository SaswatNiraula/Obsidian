using System;
using System.Security.Cryptography;
using System.Text;
using Obsidian.Protection.Common;

namespace Obsidian.Protection.Renaming
{
    internal sealed class IdentifierGenerator : IDisposable
    {
        private readonly RandomNumberGenerator _csprng;
        private readonly SHA256 _sha256;
        private readonly byte[] _seedInput;
        private uint _counter;
        private byte[] _pool = Array.Empty<byte>();
        private int _poolOffset;

        public IdentifierGenerator(string seed)
        {
            if (string.IsNullOrEmpty(seed))
            {
                _csprng = RandomNumberGenerator.Create();
            }
            else
            {
                _sha256 = SHA256.Create();
                byte[] utf8 = Encoding.UTF8.GetBytes(seed);
                _seedInput = new byte[utf8.Length + 4];
                Buffer.BlockCopy(utf8, 0, _seedInput, 0, utf8.Length);
            }
        }

        public string NextUnique(Func<string, bool> accept)
        {
            if (accept == null)
            {
                throw new ArgumentNullException(nameof(accept));
            }

            int byteLength = 4; // 8 uppercase hex chars, matching NameGenerator hex naming
            int attempts = 0;

            while (true)
            {
                if (attempts > 0 && attempts % 16 == 0 && byteLength < 8)
                {
                    byteLength++;
                }

                string candidate = GenerateHexCandidate(byteLength);
                if (accept(candidate))
                {
                    return candidate;
                }

                attempts++;
            }
        }

        public void Dispose()
        {
            if (_csprng != null)
            {
                _csprng.Dispose();
            }

            if (_sha256 != null)
            {
                _sha256.Dispose();
            }
        }

        private string GenerateHexCandidate(int byteLength)
        {
            byte[] token = new byte[byteLength];
            for (int i = 0; i < byteLength; i++)
            {
                token[i] = NextByte();
            }
            return NameGenerator.ToHex(token, byteLength);
        }

        private byte NextByte()
        {
            if (_poolOffset >= _pool.Length)
            {
                RefillPool();
            }
            return _pool[_poolOffset++];
        }

        private void RefillPool()
        {
            if (_csprng != null)
            {
                if (_pool.Length != 64)
                {
                    _pool = new byte[64];
                }
                _csprng.GetBytes(_pool);
                _poolOffset = 0;
                return;
            }

            int tail = _seedInput.Length - 4;
            _seedInput[tail] = (byte)_counter;
            _seedInput[tail + 1] = (byte)(_counter >> 8);
            _seedInput[tail + 2] = (byte)(_counter >> 16);
            _seedInput[tail + 3] = (byte)(_counter >> 24);
            _counter++;

            _pool = _sha256.ComputeHash(_seedInput);
            _poolOffset = 0;
        }
    }
}
