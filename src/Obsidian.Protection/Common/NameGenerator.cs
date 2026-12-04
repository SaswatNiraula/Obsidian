using System;
using System.Collections.Generic;
using System.Security.Cryptography;
using dnlib.DotNet;

namespace Obsidian.Protection.Common
{
    internal static class NameGenerator
    {
        public static string CreateUniqueHexTypeName(ModuleDef module)
        {
            if (module == null)
            {
                throw new ArgumentNullException(nameof(module));
            }

            using (RandomNumberGenerator rng = RandomNumberGenerator.Create())
            {
                byte[] token = new byte[4];
                while (true)
                {
                    rng.GetBytes(token);
                    string candidate = ToHex(token);
                    if (module.Find(candidate, true) == null)
                    {
                        return candidate;
                    }
                }
            }
        }

        public static string CreateUniqueHexName(RandomNumberGenerator rng, ISet<string> usedNames)
        {
            if (rng == null) throw new ArgumentNullException(nameof(rng));
            if (usedNames == null) throw new ArgumentNullException(nameof(usedNames));

            byte[] token = new byte[4];
            while (true)
            {
                rng.GetBytes(token);
                string candidate = ToHex(token);
                if (usedNames.Add(candidate))
                {
                    return candidate;
                }
            }
        }

        internal static string ToHex(byte[] bytes)
        {
            return ToHex(bytes, bytes.Length);
        }

        internal static string ToHex(byte[] bytes, int length)
        {
            char[] chars = new char[length * 2];
            const string hex = "0123456789ABCDEF";
            for (int i = 0; i < length; i++)
            {
                byte b = bytes[i];
                chars[i * 2] = hex[b >> 4];
                chars[i * 2 + 1] = hex[b & 0xF];
            }
            return new string(chars);
        }
    }
}
