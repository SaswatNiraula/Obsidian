using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
using Obsidian.Core.Configuration;

namespace Obsidian.Protection.Renaming
{
    internal static class RenameMapWriter
    {
        public static void Write(
            string path,
            string assemblyName,
            RenamingOptions options,
            IReadOnlyList<RenameMapEntry> entries)
        {
            if (string.IsNullOrWhiteSpace(path))
            {
                throw new ArgumentException("Mapping path cannot be empty.", nameof(path));
            }

            string directory = Path.GetDirectoryName(path);
            if (!string.IsNullOrEmpty(directory) && !Directory.Exists(directory))
            {
                Directory.CreateDirectory(directory);
            }

            StringBuilder sb = new StringBuilder(Math.Max(256, entries.Count * 64));
            sb.AppendLine("{");
            sb.Append("  \"version\": 1,").AppendLine();
            sb.Append("  \"assembly\": \"").Append(EscapeJson(assemblyName ?? string.Empty)).Append("\",").AppendLine();
            sb.Append("  \"mode\": \"").Append(options.Mode.ToString()).Append("\",").AppendLine();
            sb.Append("  \"seeded\": ").Append(string.IsNullOrEmpty(options.Seed) ? "false" : "true").Append(",").AppendLine();
            sb.AppendLine("  \"entries\": [");

            for (int i = 0; i < entries.Count; i++)
            {
                RenameMapEntry entry = entries[i];
                sb.Append("    { \"kind\": \"")
                  .Append(EscapeJson(entry.Kind))
                  .Append("\", \"original\": \"")
                  .Append(EscapeJson(entry.OriginalName))
                  .Append("\", \"renamed\": \"")
                  .Append(EscapeJson(entry.NewName))
                  .Append("\" }");

                if (i + 1 < entries.Count)
                {
                    sb.Append(',');
                }
                sb.AppendLine();
            }

            sb.AppendLine("  ]");
            sb.AppendLine("}");

            File.WriteAllText(path, sb.ToString(), new UTF8Encoding(false));
        }

        private static string EscapeJson(string value)
        {
            if (string.IsNullOrEmpty(value))
            {
                return string.Empty;
            }

            StringBuilder sb = new StringBuilder(value.Length + 8);
            for (int i = 0; i < value.Length; i++)
            {
                char ch = value[i];
                switch (ch)
                {
                    case '\\': sb.Append("\\\\"); break;
                    case '\"': sb.Append("\\\""); break;
                    case '\r': sb.Append("\\r"); break;
                    case '\n': sb.Append("\\n"); break;
                    case '\t': sb.Append("\\t"); break;
                    case '\b': sb.Append("\\b"); break;
                    case '\f': sb.Append("\\f"); break;
                    default:
                        if (ch < 0x20)
                        {
                            sb.AppendFormat("\\u{0:X4}", (int)ch);
                        }
                        else
                        {
                            sb.Append(ch);
                        }
                        break;
                }
            }
            return sb.ToString();
        }
    }
}
