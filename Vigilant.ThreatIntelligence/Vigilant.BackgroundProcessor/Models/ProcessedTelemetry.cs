using System.Collections.Generic;

namespace Vigilant.BackgroundProcessor.Models
{
    public class ProcessedTelemetry
    {
        // Lowercase 'id' is strictly required by Cosmos DB for indexing
        public string id { get; set; } = string.Empty;
        public string? deviceId { get; set; }
        public string timestamp { get; set; } = string.Empty;

        // Partition Key
        public string threatType { get; set; } = string.Empty;

        // Architectural Fix: Align with ThreatTelemetry payload type
        public Dictionary<string, string> metadata { get; set; } = new();

        public int riskScore { get; set; }
        public bool processed { get; set; }
    }
}