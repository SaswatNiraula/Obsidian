namespace Obsidian.Core.Configuration
{
    public sealed class StringEncryptionOptions
    {
        public bool Enabled { get; set; }
        public bool EncryptEmptyStrings { get; set; } = true;
        public int MinimumLength { get; set; }
        public bool DeduplicateStrings { get; set; } = true;
        public bool CacheDecryptedStrings { get; set; } = true;
    }
}
