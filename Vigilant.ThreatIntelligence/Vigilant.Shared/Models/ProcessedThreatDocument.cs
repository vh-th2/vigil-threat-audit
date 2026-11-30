using System.Text.Json.Serialization;

namespace Vigilant.Shared.Models;

public record ScamAnalysisResult(
    [property: JsonPropertyName("verdict")] string Verdict,               // "HighRiskScam", "Suspicious", "Safe"
    [property: JsonPropertyName("riskScore")] int RiskScore,            // 0 - 100
    [property: JsonPropertyName("threatCategory")] string ThreatCategory,
    [property: JsonPropertyName("psychologicalTactics")] List<string> PsychologicalTactics,
    [property: JsonPropertyName("extractedUrls")] List<string> ExtractedUrls,
    [property: JsonPropertyName("extractedIndicators")] List<string> ExtractedIndicators,
    [property: JsonPropertyName("userGuidance")] string UserGuidance);

public record ProcessedThreatDocument(
    [property: JsonPropertyName("id")] string Id,                      // Matches submissionId from Flutter
    [property: JsonPropertyName("tenantId")] string TenantId,          // PartitionKey: "edu-research-za" or B2B client
    [property: JsonPropertyName("ocrText")] string OcrText,
    [property: JsonPropertyName("analysis")] ScamAnalysisResult Analysis,
    [property: JsonPropertyName("processedAt")] DateTimeOffset ProcessedAt);